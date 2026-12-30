//! Read-only side-by-side comparison of two or more recorded agent runs
//! (`ord agent compare <run-a> <run-b>...`).
//!
//! Strictly offline and read-only under `LockMode::Read` (R3): writes nothing to
//! the working copy, object store, or operation log. Emits deterministic
//! `ordinality.cli.v1` JSON when `--json` is passed (R10).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use super::checkpoint::{read_run_checkpoints, write_checkpoints_json, CheckpointEntry};
use super::diff::{
    render_patches_styled, render_stat_entries_styled, render_stat_summary_styled,
    write_diff_files, write_diff_summary, FileDiff, PatchRenderMode,
};
use super::list::{format_duration, style_run_status};
use super::metadata::{format_run_status_label, read_run_metadata};
use super::scope::{delegation_scope_patterns, write_scope_json};
use super::workspace_view::{
    changed_summary_by_run_in_workspace, resolve_run_workspace, view_workspace_tree_cached,
};
use super::{
    corrupt, decode_record, paths_for_repo, resolve_run, run_end, summarize_run,
    write_run_summary_fields, DiffStat, FileChangeSummary, RunSummary, DEFAULT_CONTEXT_LINES,
};
use crate::commands::diff::{collect_matching_paths, diff_path_entries, resolve_changed_filter};
use crate::commands::{log, RunContext};
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json;
use crate::repo::LockMode;
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

/// Arguments of `ord agent compare`.
#[derive(Debug, Args)]
pub struct AgentCompareArgs {
    /// Two or more agent runs to compare (Run_ID hex prefixes).
    #[arg(value_name = "PREFIX", num_args = 2.., required = true)]
    pub runs: Vec<String>,
    /// Show per-file diffstat between compared runs' output trees.
    #[arg(long)]
    pub stat: bool,
    /// Show unified patch diffs between compared runs' output trees.
    #[arg(long)]
    pub patch: bool,
    /// Limit overlap and diff output to these file or directory paths (repeatable).
    #[arg(long = "path", value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Allowed and denied delegation path glob patterns for one agent run.
type ScopePatterns = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Collected read-only inspection data for one compared agent run.
struct ComparedRun {
    summary: RunSummary,
    timed_out: bool,
    timeout_ms: Option<u64>,
    discarded: bool,
    workspace: String,
    scope_patterns: Option<ScopePatterns>,
    checkpoints: Vec<CheckpointEntry>,
    base_view_id: ObjectId,
    base_tree: ObjectId,
    output_view_id: ObjectId,
    output_tree: ObjectId,
    changed_paths: BTreeSet<Vec<u8>>,
    changes: Vec<FileChangeSummary>,
    added_lines: u64,
    removed_lines: u64,
    binary_files: u64,
}

/// Alignment of base views and base working-copy trees across compared runs.
struct BaseAlignment {
    aligned: bool,
    same_base_view: bool,
}

/// One path touched by two or more compared runs.
struct SharedPathEntry {
    path: Vec<u8>,
    runs: Vec<String>,
    outputs_match: bool,
}

/// File overlap summary separating shared paths from per-run unique paths.
struct OverlapSummary {
    shared: Vec<SharedPathEntry>,
    unique: Vec<(String, Vec<Vec<u8>>)>,
}

/// Pairwise diff between the baseline run (`runs[0]`) and another compared run.
struct PairwiseDiff {
    left_run_id: String,
    right_run_id: String,
    diffs: Vec<FileDiff>,
}

/// Executes `ord agent compare` under a shared read lock without mutating state.
pub(super) fn agent_compare(args: &AgentCompareArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.runs.len() < 2 {
        return Err(CliError::InvalidUsage(
            "ord agent compare requires two or more agent run prefixes".to_owned(),
        ));
    }

    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let folding = repo.config().name_folding();
    let store = repo.store();

    let mut tree_cache = TreeCache::new(store);
    let mut view_trees: HashMap<(ObjectId, Vec<u8>), ObjectId> = HashMap::new();
    let mut seen_run_ids: BTreeSet<String> = BTreeSet::new();
    let mut compared_runs = Vec::with_capacity(args.runs.len());

    for prefix in &args.runs {
        let start = resolve_run(&idx, prefix)?;
        let end = run_end(&idx, start);
        let summary = summarize_run(&repo, &idx, start, end)?;
        if !seen_run_ids.insert(summary.run_id.clone()) {
            let short = log::prefix(&summary.run_id, log::RUN_PREFIX);
            return Err(CliError::InvalidUsage(format!(
                "cannot compare run {short} with itself; specify two or more distinct runs"
            )));
        }

        let run_bytes = start
            .run
            .as_deref()
            .ok_or_else(|| corrupt(start.position))?;
        let metadata = read_run_metadata(&repo, run_bytes);
        let checkpoints = read_run_checkpoints(&repo, run_bytes);
        let start_record = decode_record(&idx, start.position)?;
        let scope_patterns = start_record
            .delegation
            .as_deref()
            .and_then(|named| crate::commands::log::read_delegation_record(&repo, run_bytes, named))
            .map(|record| delegation_scope_patterns(&record, &repo.config().repository));

        let workspace_bytes = resolve_run_workspace(store, &idx, start, end, &metadata)?;
        let workspace = String::from_utf8_lossy(&workspace_bytes).into_owned();
        let base_view_id = start
            .input_view
            .as_ref()
            .ok_or_else(|| corrupt(start.position))?
            .clone();
        let base_tree =
            view_workspace_tree_cached(store, &base_view_id, &workspace_bytes, &mut view_trees)?;
        let output_view_id = end.output_view.clone();
        let output_tree =
            view_workspace_tree_cached(store, &output_view_id, &workspace_bytes, &mut view_trees)?;

        let all_changes = changed_summary_by_run_in_workspace(
            store,
            &idx,
            start,
            end,
            &workspace_bytes,
            &mut tree_cache,
        )?;
        let all_changed_paths: BTreeSet<Vec<u8>> =
            all_changes.iter().map(|c| c.path.clone()).collect();
        let filtered_paths = filter_paths_lenient(&all_changed_paths, &include, folding)?;
        let changes: Vec<FileChangeSummary> = all_changes
            .into_iter()
            .filter(|c| filtered_paths.contains(&c.path))
            .collect();

        let (added_lines, removed_lines, binary_files) = aggregate_diffstats(&changes);
        compared_runs.push(ComparedRun {
            summary,
            timed_out: metadata.timed_out,
            timeout_ms: metadata.timeout_ms,
            discarded: metadata.discarded,
            workspace,
            scope_patterns,
            checkpoints,
            base_view_id,
            base_tree,
            output_view_id,
            output_tree,
            changed_paths: filtered_paths,
            changes,
            added_lines,
            removed_lines,
            binary_files,
        });
    }

    let alignment = compute_base_alignment(&compared_runs);
    let overlap = compute_overlap(&compared_runs, &mut tree_cache)?;
    let comparisons = if args.stat || args.patch {
        Some(compute_pairwise_diffs(
            store,
            &compared_runs,
            &include,
            folding,
            &mut tree_cache,
            args.patch,
        )?)
    } else {
        None
    };

    if ctx.is_json() {
        return print_compare_json(
            ctx,
            &compared_runs,
            &alignment,
            &overlap,
            comparisons.as_deref(),
            args.patch,
        );
    }

    let out = render_compare_human(
        ctx,
        &compared_runs,
        &alignment,
        &overlap,
        comparisons.as_deref(),
        args.stat,
        args.patch,
    );
    log::print_paged(&out, ctx)
}

fn aggregate_diffstats(changes: &[FileChangeSummary]) -> (u64, u64, u64) {
    let mut added: u64 = 0;
    let mut removed: u64 = 0;
    let mut binary: u64 = 0;
    for change in changes {
        match change.stat {
            DiffStat::Lines {
                added: a,
                removed: r,
            } => {
                added = added.saturating_add(a);
                removed = removed.saturating_add(r);
            }
            DiffStat::Binary => {
                binary = binary.saturating_add(1);
            }
            DiffStat::Unavailable => {}
        }
    }
    (added, removed, binary)
}

fn filter_paths_lenient(
    paths: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    folding: NameFolding,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() {
        return Ok(paths.clone());
    }
    let mut matched = BTreeSet::new();
    for filter in include {
        if let Some(prefix) = resolve_changed_filter(paths, filter, folding)? {
            collect_matching_paths(paths, &prefix, &mut matched);
        }
    }
    Ok(matched)
}

fn compute_base_alignment(runs: &[ComparedRun]) -> BaseAlignment {
    let Some(first) = runs.first() else {
        return BaseAlignment {
            aligned: true,
            same_base_view: true,
        };
    };
    let aligned = runs.iter().all(|r| r.base_tree == first.base_tree);
    let same_base_view = runs.iter().all(|r| r.base_view_id == first.base_view_id);
    BaseAlignment {
        aligned,
        same_base_view,
    }
}

fn compute_overlap(
    runs: &[ComparedRun],
    tree_cache: &mut TreeCache<'_>,
) -> Result<OverlapSummary, CliError> {
    let mut path_to_indices: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (idx, run) in runs.iter().enumerate() {
        for path in &run.changed_paths {
            path_to_indices.entry(path.clone()).or_default().push(idx);
        }
    }

    let mut shared = Vec::new();
    let mut unique_by_idx: Vec<Vec<Vec<u8>>> = vec![Vec::new(); runs.len()];

    for (path, indices) in path_to_indices {
        if indices.len() >= 2 {
            let mut entries = Vec::with_capacity(indices.len());
            let mut run_ids = Vec::with_capacity(indices.len());
            for &i in &indices {
                if let Some(run) = runs.get(i) {
                    run_ids.push(run.summary.run_id.clone());
                    entries.push(tree_cache.flat_entry_at(&run.output_tree, &path)?);
                }
            }
            let outputs_match = entries
                .first()
                .is_none_or(|first| entries.iter().all(|e| e == first));
            shared.push(SharedPathEntry {
                path,
                runs: run_ids,
                outputs_match,
            });
        } else if let Some(&only_idx) = indices.first()
            && let Some(slot) = unique_by_idx.get_mut(only_idx)
        {
            slot.push(path);
        }
    }

    let unique = runs
        .iter()
        .zip(unique_by_idx)
        .map(|(run, paths)| (run.summary.run_id.clone(), paths))
        .collect();

    Ok(OverlapSummary { shared, unique })
}

fn compute_pairwise_diffs(
    store: &dyn ObjectStore,
    runs: &[ComparedRun],
    include: &[Vec<u8>],
    folding: NameFolding,
    tree_cache: &mut TreeCache<'_>,
    include_patch: bool,
) -> Result<Vec<PairwiseDiff>, CliError> {
    let Some((baseline, others)) = runs.split_first() else {
        return Ok(Vec::new());
    };
    let mut comparisons = Vec::with_capacity(others.len());
    for other in others {
        let mut diff_paths = BTreeSet::new();
        tree_cache.diff_paths_into(&baseline.output_tree, &other.output_tree, &mut diff_paths)?;
        let selected = filter_paths_lenient(&diff_paths, include, folding)?;
        let mut diffs = Vec::new();
        for path in &selected {
            let left = tree_cache.flat_entry_at(&baseline.output_tree, path)?;
            let right = tree_cache.flat_entry_at(&other.output_tree, path)?;
            if left == right {
                continue;
            }
            diffs.push(diff_path_entries(
                store,
                path,
                left.as_ref(),
                right.as_ref(),
                DEFAULT_CONTEXT_LINES,
                include_patch,
            )?);
        }
        comparisons.push(PairwiseDiff {
            left_run_id: baseline.summary.run_id.clone(),
            right_run_id: other.summary.run_id.clone(),
            diffs,
        });
    }
    Ok(comparisons)
}

fn print_compare_json(
    ctx: &RunContext,
    runs: &[ComparedRun],
    alignment: &BaseAlignment,
    overlap: &OverlapSummary,
    comparisons: Option<&[PairwiseDiff]>,
    include_patch: bool,
) -> Result<(), CliError> {
    json::print_success_stream(ctx, "agent compare", |w| {
        w.object(|obj| {
            obj.field_array("runs", |arr| {
                for run in runs {
                    arr.object(|item| {
                        write_run_summary_fields(item, &run.summary);
                        item.field_bool("timed_out", run.timed_out);
                        item.field_opt_u64("timeout_ms", run.timeout_ms);
                        item.field_bool("discarded", run.discarded);
                        let ws = escape_cow(run.workspace.as_bytes());
                        item.field_str("workspace", &ws);
                        write_scope_json(item, run.scope_patterns.as_ref());
                        item.field_str("base_view_id", &run.base_view_id.render());
                        item.field_str("base_tree", &run.base_tree.render());
                        item.field_str("output_view_id", &run.output_view_id.render());
                        item.field_str("output_tree", &run.output_tree.render());
                        item.field_u64(
                            "checkpoint_count",
                            u64::try_from(run.checkpoints.len()).unwrap_or(u64::MAX),
                        );
                        write_checkpoints_json(item, &run.checkpoints);
                        item.field_u64(
                            "changed_file_count",
                            u64::try_from(run.changes.len()).unwrap_or(u64::MAX),
                        );
                        item.field_u64("added_lines", run.added_lines);
                        item.field_u64("removed_lines", run.removed_lines);
                        item.field_u64("binary_files", run.binary_files);
                        item.field_array("changed_paths", |paths_arr| {
                            for change in &run.changes {
                                let p = escape_cow(&change.path);
                                paths_arr.str(&p);
                            }
                        });
                    });
                }
            });

            obj.field_object("base_alignment", |ba| {
                ba.field_bool("aligned", alignment.aligned);
                ba.field_bool("same_base_view", alignment.same_base_view);
                ba.field_array("bases", |arr| {
                    for run in runs {
                        arr.object(|b| {
                            b.field_str("run_id", &run.summary.run_id);
                            let ws = escape_cow(run.workspace.as_bytes());
                            b.field_str("workspace", &ws);
                            b.field_str("base_view_id", &run.base_view_id.render());
                            b.field_str("base_tree", &run.base_tree.render());
                        });
                    }
                });
            });

            obj.field_object("overlap", |ov| {
                ov.field_array("shared_paths", |arr| {
                    for entry in &overlap.shared {
                        arr.object(|s| {
                            let p = escape_cow(&entry.path);
                            s.field_str("path", &p);
                            s.field_array("runs", |ra| {
                                for r in &entry.runs {
                                    ra.str(r);
                                }
                            });
                            s.field_bool("outputs_match", entry.outputs_match);
                        });
                    }
                });
                ov.field_array("unique_paths", |arr| {
                    for (run_id, paths) in &overlap.unique {
                        arr.object(|u| {
                            u.field_str("run_id", run_id);
                            u.field_array("paths", |pa| {
                                for path in paths {
                                    let p = escape_cow(path);
                                    pa.str(&p);
                                }
                            });
                        });
                    }
                });
            });

            if let Some(pairs) = comparisons {
                obj.field_array("comparisons", |arr| {
                    for pair in pairs {
                        arr.object(|p| {
                            p.field_str("left_run_id", &pair.left_run_id);
                            p.field_str("right_run_id", &pair.right_run_id);
                            p.field_array("files", |fa| {
                                write_diff_files(fa, &pair.diffs, include_patch);
                            });
                            p.field_object("summary", |s| write_diff_summary(s, &pair.diffs));
                        });
                    }
                });
            }
        });
    })
}

fn format_timeout_cell(timed_out: bool, timeout_ms: Option<u64>) -> String {
    if !timed_out {
        return "no".to_owned();
    }
    match timeout_ms {
        Some(ms) => format!("yes ({ms}ms)"),
        None => "yes".to_owned(),
    }
}

fn format_diffstat_cell(added: u64, removed: u64, binary: u64) -> String {
    if binary > 0 {
        format!("+{added}/-{removed} ({binary} bin)")
    } else {
        format!("+{added}/-{removed}")
    }
}

fn render_compare_human(
    ctx: &RunContext,
    runs: &[ComparedRun],
    alignment: &BaseAlignment,
    overlap: &OverlapSummary,
    comparisons: Option<&[PairwiseDiff]>,
    show_stat: bool,
    show_patch: bool,
) -> String {
    let style = ctx.presentation().style();
    let run_unique = crate::term::shortest_unique_prefixes(
        runs.iter().map(|r| r.summary.run_id.as_str()),
        crate::term::MIN_UNIQUE_PREFIX,
    );

    let run_w = log::RUN_PREFIX.max("RUN".len());
    let status_labels: Vec<String> = runs
        .iter()
        .map(|r| {
            let mut label = format_run_status_label(r.summary.status, r.summary.exit_code);
            if r.discarded {
                label.push_str(" [discarded]");
            }
            label
        })
        .collect();
    let status_w = status_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(6)
        .max("STATUS".len());
    let exit_labels: Vec<String> = runs
        .iter()
        .map(|r| {
            r.summary
                .exit_code
                .map_or_else(|| "-".to_owned(), |c| c.to_string())
        })
        .collect();
    let exit_w = exit_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(1)
        .max("EXIT".len());
    let timeout_labels: Vec<String> = runs
        .iter()
        .map(|r| format_timeout_cell(r.timed_out, r.timeout_ms))
        .collect();
    let timeout_w = timeout_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(2)
        .max("TIMEOUT".len());
    let duration_labels: Vec<String> = runs
        .iter()
        .map(|r| format_duration(r.summary.duration_secs))
        .collect();
    let duration_w = duration_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(1)
        .max("DURATION".len());
    let ckpt_labels: Vec<String> = runs
        .iter()
        .map(|r| r.checkpoints.len().to_string())
        .collect();
    let ckpt_w = ckpt_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(1)
        .max("CKPTS".len());
    let files_labels: Vec<String> = runs.iter().map(|r| r.changes.len().to_string()).collect();
    let files_w = files_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(1)
        .max("FILES".len());
    let stat_labels: Vec<String> = runs
        .iter()
        .map(|r| format_diffstat_cell(r.added_lines, r.removed_lines, r.binary_files))
        .collect();
    let stat_w = stat_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(5)
        .max("DIFFSTAT".len());
    let ws_labels: Vec<String> = runs
        .iter()
        .map(|r| escape(r.workspace.as_bytes()))
        .collect();
    let ws_w = ws_labels
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(7)
        .max("WORKSPACE".len());

    let mut out = String::new();
    let header_line = format!(
        "{:<run_w$}  {:<status_w$}  {:<exit_w$}  {:<timeout_w$}  {:<duration_w$}  {:<ckpt_w$}  {:<files_w$}  {:<stat_w$}  {:<ws_w$}",
        "RUN", "STATUS", "EXIT", "TIMEOUT", "DURATION", "CKPTS", "FILES", "DIFFSTAT", "WORKSPACE",
    );
    let _ = writeln!(out, "{}", style.header(&header_line));

    for idx in 0..runs.len() {
        let Some(run) = runs.get(idx) else { continue };
        let displayed = log::prefix(&run.summary.run_id, log::RUN_PREFIX);
        let unique_len = run_unique
            .get(&run.summary.run_id)
            .copied()
            .unwrap_or(crate::term::MIN_UNIQUE_PREFIX);
        let prefix_styled =
            style.format_unique_prefix(displayed, unique_len, crate::term::Style::change_id_unique);
        let status_plain = status_labels.get(idx).map(String::as_str).unwrap_or("");
        let status_padded = format!("{status_plain:<status_w$}");
        let status_styled = style_run_status(
            run.summary.status,
            run.summary.exit_code,
            &status_padded,
            style,
        );
        let exit_plain = exit_labels.get(idx).map(String::as_str).unwrap_or("-");
        let timeout_plain = timeout_labels.get(idx).map(String::as_str).unwrap_or("no");
        let dur_plain = duration_labels.get(idx).map(String::as_str).unwrap_or("-");
        let ckpt_plain = ckpt_labels.get(idx).map(String::as_str).unwrap_or("0");
        let files_plain = files_labels.get(idx).map(String::as_str).unwrap_or("0");
        let stat_plain = stat_labels.get(idx).map(String::as_str).unwrap_or("+0/-0");
        let ws_plain = ws_labels.get(idx).map(String::as_str).unwrap_or("default");

        let _ = writeln!(
            out,
            "{prefix_styled}  {status_styled}  {exit_plain:<exit_w$}  {timeout_plain:<timeout_w$}  {dur_plain:<duration_w$}  {ckpt_plain:<ckpt_w$}  {files_plain:<files_w$}  {stat_plain:<stat_w$}  {ws_plain:<ws_w$}",
        );
    }

    // Base-view alignment section.
    let _ = writeln!(out);
    if alignment.aligned {
        let base_prefix = runs
            .first()
            .map(|r| log::hex_prefix(r.base_tree.digest(), log::HEX_PREFIX))
            .unwrap_or_default();
        if alignment.same_base_view {
            let _ = writeln!(
                out,
                "{} {}",
                style.header("base alignment:"),
                style.ok(&format!("aligned (base tree {base_prefix})"))
            );
        } else {
            let _ = writeln!(
                out,
                "{} {}",
                style.header("base alignment:"),
                style.ok(&format!(
                    "aligned (same base tree {base_prefix}; distinct base views)"
                ))
            );
        }
    } else {
        let _ = writeln!(
            out,
            "{} {}",
            style.header("base alignment:"),
            style.warning("diverged (runs started from different base trees)")
        );
        for run in runs {
            let short = log::prefix(&run.summary.run_id, log::RUN_PREFIX);
            let tree_short = log::hex_prefix(run.base_tree.digest(), log::HEX_PREFIX);
            let view_short = log::hex_prefix(run.base_view_id.digest(), log::HEX_PREFIX);
            let ws = escape(run.workspace.as_bytes());
            let _ = writeln!(
                out,
                "  {short}  workspace={ws}  base_tree={tree_short}  base_view={view_short}"
            );
        }
    }

    // File overlap section.
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", style.header("file overlap:"));
    if overlap.shared.is_empty() {
        let _ = writeln!(out, "  shared (0): {}", style.dim("(none)"));
    } else {
        let _ = writeln!(out, "  shared ({}):", overlap.shared.len());
        for entry in &overlap.shared {
            let path_esc = escape(&entry.path);
            let short_runs: Vec<&str> = entry
                .runs
                .iter()
                .map(|r| log::prefix(r, log::RUN_PREFIX))
                .collect();
            let verdict = if entry.outputs_match {
                style.ok("same output")
            } else {
                style.warning("differs")
            };
            let _ = writeln!(
                out,
                "    {path_esc}  [{}]  ({verdict})",
                short_runs.join(", ")
            );
        }
    }
    for (run_id, paths) in &overlap.unique {
        let short = log::prefix(run_id, log::RUN_PREFIX);
        if paths.is_empty() {
            let _ = writeln!(out, "  unique to {short} (0): {}", style.dim("(none)"));
        } else {
            let _ = writeln!(out, "  unique to {short} ({}):", paths.len());
            for path in paths {
                let _ = writeln!(out, "    {}", escape(path));
            }
        }
    }

    // Optional pairwise --stat / --patch section.
    if let Some(pairs) = comparisons {
        let patch_mode = PatchRenderMode::from_context(ctx);
        for pair in pairs {
            let left_short = log::prefix(&pair.left_run_id, log::RUN_PREFIX);
            let right_short = log::prefix(&pair.right_run_id, log::RUN_PREFIX);
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{}",
                style.header(&format!("diff {left_short}..{right_short}:"))
            );
            if pair.diffs.is_empty() {
                let _ = writeln!(out, "  {}", style.dim("no differences"));
                continue;
            }
            if show_stat {
                render_stat_entries_styled(&mut out, &pair.diffs, "  ", style);
                render_stat_summary_styled(&mut out, &pair.diffs, style);
            }
            if show_patch {
                if show_stat {
                    let _ = writeln!(out);
                }
                render_patches_styled(&mut out, &pair.diffs, style, patch_mode);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests;
