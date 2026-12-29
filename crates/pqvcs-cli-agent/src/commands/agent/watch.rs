//! Read-only live working-copy watcher for active `ord agent` runs (`ord agent watch`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::time::Duration;

use clap::Args;
use pqvcs_cli_engine::commands::diff_core::{
    diff_path_entries, render_patches_styled, render_stat_entries_styled, write_diff_files,
    FileDiff, PatchRenderMode,
};
use pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES;
use pqvcs_cli_engine::wc::overlay::ScanOverlayStore;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{ActionType, DelegationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::scope::{delegation_scope_patterns, uncovered_paths};
use super::{
    classify_run_status_with_open, corrupt, decode_record, resolve_run, run_end, style_file_action,
    view_root_tree_cached, FileAction, RunListIndex, RunStatus,
};
use crate::commands::{log, open_index_read_only, RunContext};
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json::JsonWriter;
use crate::repo::LockMode;
use crate::wc;
use crate::wc::tree::TreeCache;

const MIN_WATCH_INTERVAL: Duration = Duration::from_millis(10);
const MAX_WATCH_INTERVAL: Duration = Duration::from_secs(3_600);

fn parse_watch_interval(raw: &str) -> Result<Duration, String> {
    if raw.is_empty() {
        return Err("interval cannot be empty".to_owned());
    }
    let duration = if let Some(ms_str) = raw.strip_suffix("ms") {
        let ms = ms_str
            .parse::<u64>()
            .map_err(|_| format!("invalid interval '{raw}': expected e.g. 500ms or 2s"))?;
        Duration::from_millis(ms)
    } else if let Some(sec_str) = raw.strip_suffix('s') {
        let secs = sec_str
            .parse::<u64>()
            .map_err(|_| format!("invalid interval '{raw}': expected e.g. 500ms or 2s"))?;
        Duration::from_secs(secs)
    } else if let Some(min_str) = raw.strip_suffix('m') {
        let mins = min_str
            .parse::<u64>()
            .map_err(|_| format!("invalid interval '{raw}': expected e.g. 500ms or 2s"))?;
        let secs = mins
            .checked_mul(60)
            .ok_or_else(|| format!("interval '{raw}' is too large"))?;
        Duration::from_secs(secs)
    } else {
        return Err(format!(
            "invalid interval '{raw}': expected a duration with unit ms, s, or m (for example 500ms or 2s)"
        ));
    };
    if duration < MIN_WATCH_INTERVAL || duration > MAX_WATCH_INTERVAL {
        return Err(format!("interval '{raw}' must be between 10ms and 1h"));
    }
    Ok(duration)
}

/// Arguments of `ord agent watch`.
#[derive(Debug, Args)]
pub struct AgentWatchArgs {
    /// The agent run to watch (a Run_ID hex prefix; defaults to the sole active run).
    #[arg(value_name = "PREFIX")]
    pub run: Option<String>,
    /// Polling interval between read-only scans (for example `500ms` or `2s`).
    #[arg(
        long = "interval",
        value_name = "DURATION",
        default_value = "500ms",
        value_parser = parse_watch_interval
    )]
    pub interval: Duration,
    /// Include per-file line diffstats (`+N -M`).
    #[arg(long)]
    pub stat: bool,
    /// Include unified patch diffs for changed files.
    #[arg(long)]
    pub patch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WatchedFingerprint {
    action: FileAction,
    after_target: Option<ObjectId>,
    in_scope: bool,
}

#[derive(Debug, Clone)]
struct WatchedFile {
    path: Vec<u8>,
    action: FileAction,
    fingerprint: WatchedFingerprint,
    diff: Option<FileDiff>,
}

struct PollSnapshot {
    run_id: String,
    status: RunStatus,
    allow_patterns: Vec<Vec<u8>>,
    deny_patterns: Vec<Vec<u8>>,
    files: BTreeMap<Vec<u8>, WatchedFile>,
}

/// Watches an active agent run read-only (`LockMode::Read` per poll cycle,
/// dropped between intervals) and streams uncommitted working-copy deltas
/// against `start.input_view` until the run's active lock is released.
pub(super) fn agent_watch(args: &AgentWatchArgs, ctx: &RunContext) -> Result<(), CliError> {
    let target_run_id = resolve_initial_watch_run(args.run.as_deref(), ctx)?;
    let style = ctx.presentation().style();
    let patch_mode = PatchRenderMode::from_context(ctx);
    let mut previous: BTreeMap<Vec<u8>, WatchedFingerprint> = BTreeMap::new();
    let mut first_poll = true;

    loop {
        let snapshot = poll_once(&target_run_id, args.stat || args.patch, args.patch, ctx)?;

        if first_poll && !ctx.is_json() {
            let run_prefix = log::prefix(&snapshot.run_id, log::RUN_PREFIX);
            let mut header = String::new();
            let _ = writeln!(
                header,
                "{} {} {}",
                style.header("watching agent run"),
                style.change_id_unique(run_prefix),
                style.dim(&format!("({})", snapshot.status.as_str())),
            );
            ctx.print_human(&header)?;
        }

        let current_fingerprints: BTreeMap<Vec<u8>, WatchedFingerprint> = snapshot
            .files
            .iter()
            .map(|(path, file)| (path.clone(), file.fingerprint.clone()))
            .collect();

        let has_delta = if first_poll {
            !snapshot.files.is_empty()
        } else {
            current_fingerprints != previous
        };

        if has_delta {
            let changed_files: Vec<&WatchedFile> = snapshot
                .files
                .iter()
                .filter(|(path, file)| first_poll || previous.get(*path) != Some(&file.fingerprint))
                .map(|(_, file)| file)
                .collect();
            let reverted_paths: Vec<Vec<u8>> = if first_poll {
                Vec::new()
            } else {
                previous
                    .keys()
                    .filter(|path| !snapshot.files.contains_key(*path))
                    .cloned()
                    .collect()
            };

            if ctx.is_json() {
                let line = format_watch_event_json(
                    "change",
                    &snapshot,
                    &changed_files,
                    &reverted_paths,
                    args.patch,
                );
                ctx.print_stdout(&line)?;
            } else {
                let text = format_watch_event_human(
                    &changed_files,
                    &reverted_paths,
                    args.stat,
                    args.patch,
                    style,
                    patch_mode,
                );
                ctx.print_human(&text)?;
            }
            previous = current_fingerprints;
        }

        first_poll = false;

        if snapshot.status != RunStatus::Active {
            if ctx.is_json() {
                let line = format_watch_event_json("ended", &snapshot, &[], &[], false);
                ctx.print_stdout(&line)?;
            } else {
                let run_prefix = log::prefix(&snapshot.run_id, log::RUN_PREFIX);
                ctx.print_human(&format!(
                    "agent run {run_prefix} {}.\n",
                    snapshot.status.as_str()
                ))?;
            }
            return Ok(());
        }

        std::thread::sleep(args.interval);
    }
}

fn resolve_initial_watch_run(
    explicit_prefix: Option<&str>,
    ctx: &RunContext,
) -> Result<String, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;

    if let Some(prefix) = explicit_prefix {
        let start = resolve_run(&idx, prefix)?;
        let run = start
            .run
            .as_deref()
            .ok_or_else(|| corrupt(start.position))?;
        return Ok(hex::encode(run));
    }

    let run_index = RunListIndex::build(&idx);
    let mut active_runs = Vec::new();
    for entry in run_index.iter_newest_first() {
        let end = run_index.end_of(entry);
        let is_open = run_index.is_open(entry.start);
        if classify_run_status_with_open(&repo, entry.start, end, is_open)? == RunStatus::Active
            && let Some(run) = entry.start.run.as_deref()
        {
            active_runs.push(hex::encode(run));
        }
    }

    match active_runs.as_slice() {
        [] => Err(CliError::BadAgentArgs(
            "no active agent run found; pass a run prefix to inspect a finished run",
        )),
        [sole] => Ok(sole.clone()),
        _ => Err(CliError::BadAgentArgs(
            "multiple active agent runs found; pass an explicit run prefix",
        )),
    }
}

fn poll_once(
    target_run_id: &str,
    compute_diffs: bool,
    include_patch: bool,
    ctx: &RunContext,
) -> Result<PollSnapshot, CliError> {
    // Open under LockMode::Read for this poll cycle only; dropped on return.
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let start = resolve_run(&idx, target_run_id)?;
    let end = run_end(&idx, start);
    let is_open = idx.run_is_open(&start.op_id);
    let status = classify_run_status_with_open(&repo, start, end, is_open)?;
    let run_bytes = start
        .run
        .as_deref()
        .ok_or_else(|| corrupt(start.position))?;
    let start_record = decode_record(&idx, start.position)?;
    let delegation_record: Option<DelegationRecord> = start_record
        .delegation
        .as_deref()
        .and_then(|named| crate::commands::log::read_delegation_record(&repo, run_bytes, named));
    let (allow_patterns, deny_patterns) = delegation_record
        .as_ref()
        .map(|rec| delegation_scope_patterns(rec, &repo.config().repository))
        .unwrap_or_default();

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = wc::scan::scan_revision_with_store_for_status(&repo, &idx, &overlay)?;

    let before_view_id = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let mut view_trees = HashMap::new();
    let before_tree = view_root_tree_cached(&overlay, before_view_id, &mut view_trees)?;

    let live_tree = if let Some((ref new_view, _)) = scan.changed {
        let wc_id = repo.workspace_working_copy(new_view)?;
        Change::decode(&overlay.get(wc_id)?)
            .map_err(KernelError::from)?
            .tree
    } else if let Some(current_view_id) = idx.current_view() {
        let current_view =
            View::decode(&overlay.get(current_view_id)?).map_err(KernelError::from)?;
        let wc_id = repo.workspace_working_copy(&current_view)?;
        Change::decode(&overlay.get(wc_id)?)
            .map_err(KernelError::from)?
            .tree
    } else {
        before_tree.clone()
    };

    let mut tree_cache = TreeCache::new(&overlay);
    let mut diff_entries = BTreeMap::new();
    tree_cache.diff_entries_into(&before_tree, &live_tree, &mut |path, entry| {
        diff_entries.insert(path, entry);
    })?;

    let all_paths: Vec<Vec<u8>> = diff_entries.keys().cloned().collect();
    let out_of_scope_set: BTreeSet<Vec<u8>> = delegation_record
        .as_ref()
        .map(|rec| {
            uncovered_paths(rec, &repo.config().repository, ActionType::Land, &all_paths)
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    let mut files = BTreeMap::new();
    for (path, entry) in diff_entries {
        let action = match (&entry.old, &entry.new) {
            (None, Some(_)) => FileAction::Added,
            (Some(_), None) => FileAction::Deleted,
            _ => FileAction::Modified,
        };
        let in_scope = !out_of_scope_set.contains(&path);
        let after_target = entry.new.as_ref().map(|e| e.target.clone());
        let diff = if compute_diffs {
            Some(diff_path_entries(
                &overlay,
                &path,
                entry.old.as_ref(),
                entry.new.as_ref(),
                DEFAULT_CONTEXT_LINES,
                include_patch,
            )?)
        } else {
            None
        };
        files.insert(
            path.clone(),
            WatchedFile {
                path,
                action,
                fingerprint: WatchedFingerprint {
                    action,
                    after_target,
                    in_scope,
                },
                diff,
            },
        );
    }

    Ok(PollSnapshot {
        run_id: hex::encode(run_bytes),
        status,
        allow_patterns,
        deny_patterns,
        files,
    })
}

fn format_watch_event_human(
    changed: &[&WatchedFile],
    reverted: &[Vec<u8>],
    stat: bool,
    patch: bool,
    style: crate::term::Style,
    patch_mode: PatchRenderMode,
) -> String {
    let mut out = String::new();
    let mut stat_diffs = Vec::new();
    for file in changed {
        let code = style_file_action(file.action, style);
        let path_str = escape(&file.path);
        let scope_badge = if file.fingerprint.in_scope {
            String::new()
        } else {
            format!("  {}", style.conflict("[OUT OF SCOPE]"))
        };
        if stat && let Some(ref d) = file.diff {
            let mut stat_line = String::new();
            render_stat_entries_styled(&mut stat_line, std::slice::from_ref(d), "", style);
            let trimmed = stat_line.trim_end_matches('\n');
            let _ = writeln!(out, "{trimmed}{scope_badge}");
        } else {
            let _ = writeln!(out, "{code} {path_str}{scope_badge}");
        }
        if patch && let Some(ref d) = file.diff {
            stat_diffs.push(d.clone());
        }
    }
    for path in reverted {
        let _ = writeln!(
            out,
            "{} {}",
            style.dim("R"),
            style.dim(&format!("{} (reverted to run start)", escape(path)))
        );
    }
    if patch && !stat_diffs.is_empty() {
        render_patches_styled(&mut out, &stat_diffs, style, patch_mode);
    }
    out
}

fn format_watch_event_json(
    event: &str,
    snapshot: &PollSnapshot,
    changed: &[&WatchedFile],
    reverted: &[Vec<u8>],
    include_patch: bool,
) -> String {
    let mut w = JsonWriter::new();
    w.object(|obj| {
        obj.field_str("event", event);
        obj.field_str("run_id", &snapshot.run_id);
        obj.field_str("status", snapshot.status.as_str());
        obj.field_array("scope", |arr| {
            for p in &snapshot.allow_patterns {
                let esc = escape_cow(p);
                arr.str(&esc);
            }
        });
        obj.field_array("deny_paths", |arr| {
            for p in &snapshot.deny_patterns {
                let esc = escape_cow(p);
                arr.str(&esc);
            }
        });
        let out_of_scope_count = u64::try_from(
            snapshot
                .files
                .values()
                .filter(|f| !f.fingerprint.in_scope)
                .count(),
        )
        .unwrap_or(u64::MAX);
        obj.field_u64("out_of_scope_count", out_of_scope_count);
        obj.field_array("files", |arr| {
            for file in changed {
                let path_esc = escape_cow(&file.path);
                arr.object(|item| {
                    item.field_str("path", &path_esc);
                    item.field_str("action", file.action.as_str());
                    item.field_bool("in_scope", file.fingerprint.in_scope);
                    item.field_bool("out_of_scope", !file.fingerprint.in_scope);
                    if let Some(ref d) = file.diff {
                        item.field_opt_u64(
                            "insertions",
                            d.insertions.map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
                        );
                        item.field_opt_u64(
                            "deletions",
                            d.deletions.map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
                        );
                        item.field_bool("binary", d.binary);
                        if include_patch {
                            item.field_opt_str("patch", d.patch.as_deref());
                        }
                    }
                });
            }
        });
        obj.field_array("reverted", |arr| {
            for path in reverted {
                let esc = escape_cow(path);
                arr.str(&esc);
            }
        });
        if include_patch {
            let patch_diffs: Vec<FileDiff> =
                changed.iter().filter_map(|f| f.diff.clone()).collect();
            obj.field_array("diffs", |arr| {
                write_diff_files(arr, &patch_diffs, true);
            });
        }
    });
    let mut buf = w.into_string();
    buf.push('\n');
    buf
}

#[cfg(test)]
mod tests;
