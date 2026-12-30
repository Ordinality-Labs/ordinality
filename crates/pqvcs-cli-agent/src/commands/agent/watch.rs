//! Read-only live working-copy watcher for active `ord agent` runs (`ord agent watch`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use clap::Args;
use pqvcs_cli_core::workspace_registry;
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

use super::metadata::read_run_metadata;
use super::scope::{delegation_scope_patterns, uncovered_paths};
use super::{
    classify_run_status_with_open, corrupt, decode_record, resolve_run, run_end, style_file_action,
    FileAction, RunListIndex, RunStatus,
};
use crate::commands::{log, open_index_read_only, RunContext};
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json::JsonWriter;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc;
use crate::wc::tree::TreeCache;

const MIN_WATCH_INTERVAL: Duration = Duration::from_millis(10);
const MAX_WATCH_INTERVAL: Duration = Duration::from_secs(3_600);
/// Upper bound on simultaneously watched runs so polling does not starve active agent writes.
pub(super) const MAX_WATCHED_RUNS: usize = 16;
const SECONDARY_LOCK_TIMEOUT: Duration = Duration::from_millis(250);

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
    /// Agent run(s) to watch (Run_ID hex prefixes; defaults to the sole active run unless `--all` is set).
    #[arg(value_name = "PREFIX")]
    pub runs: Vec<String>,
    /// Watch all active agent runs across all linked workspaces.
    #[arg(long, conflicts_with = "runs")]
    pub all: bool,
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
    workspace: String,
    status: RunStatus,
    available: bool,
    unavailable_reason: Option<String>,
    allow_patterns: Vec<Vec<u8>>,
    deny_patterns: Vec<Vec<u8>>,
    files: BTreeMap<Vec<u8>, WatchedFile>,
}

struct TrackedRun {
    run_id: String,
    previous: BTreeMap<Vec<u8>, WatchedFingerprint>,
    first_poll: bool,
    announced_unavailable: Option<String>,
    finished: bool,
}

impl TrackedRun {
    fn new(run_id: String) -> Self {
        Self {
            run_id,
            previous: BTreeMap::new(),
            first_poll: true,
            announced_unavailable: None,
            finished: false,
        }
    }
}

/// Watches one or more active agent runs read-only (`LockMode::Read` per poll
/// cycle, dropped between intervals) across their originating workspaces and
/// streams uncommitted working-copy deltas against `start.input_view` until
/// all watched runs end.
pub(super) fn agent_watch(args: &AgentWatchArgs, ctx: &RunContext) -> Result<(), CliError> {
    let initial_run_ids = resolve_initial_watch_runs(args, ctx)?;
    if initial_run_ids.is_empty() {
        if !ctx.is_json() {
            ctx.print_human("no active agent runs found.\n")?;
        }
        return Ok(());
    }

    let style = ctx.presentation().style();
    let patch_mode = PatchRenderMode::from_context(ctx);
    let mut tracked: Vec<TrackedRun> = initial_run_ids.into_iter().map(TrackedRun::new).collect();

    loop {
        let snapshots = poll_cycle(
            &mut tracked,
            args.all,
            args.stat || args.patch,
            args.patch,
            ctx,
        )?;
        let multiplexed = args.all || tracked.len() > 1;

        for (run_state, snapshot) in tracked.iter_mut().zip(snapshots) {
            let Some(snapshot) = snapshot else {
                continue;
            };
            let run_prefix = log::prefix(&snapshot.run_id, log::RUN_PREFIX);

            if run_state.first_poll && !ctx.is_json() {
                let mut header = String::new();
                let _ = writeln!(
                    header,
                    "{} {} {} {}",
                    style.header("watching agent run"),
                    style.change_id_unique(run_prefix),
                    style.branch_badge(&escape(snapshot.workspace.as_bytes())),
                    style.dim(&format!("({})", snapshot.status.as_str())),
                );
                ctx.print_human(&header)?;
            }

            if !snapshot.available {
                let reason = snapshot
                    .unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "workspace unavailable".to_owned());
                if run_state.announced_unavailable.as_deref() != Some(reason.as_str()) {
                    if ctx.is_json() {
                        let line =
                            format_watch_event_json("unavailable", &snapshot, &[], &[], false);
                        ctx.print_stdout(&line)?;
                    } else {
                        let label = format_run_label(run_prefix, &snapshot.workspace, style);
                        ctx.print_human(&format!(
                            "{label}{} ({})\n",
                            style.conflict("workspace unavailable"),
                            escape(reason.as_bytes()),
                        ))?;
                    }
                    run_state.announced_unavailable = Some(reason);
                }
            } else {
                run_state.announced_unavailable = None;
                let current_fingerprints: BTreeMap<Vec<u8>, WatchedFingerprint> = snapshot
                    .files
                    .iter()
                    .map(|(path, file)| (path.clone(), file.fingerprint.clone()))
                    .collect();

                let has_delta = if run_state.first_poll {
                    !snapshot.files.is_empty()
                } else {
                    current_fingerprints != run_state.previous
                };

                if has_delta {
                    let changed_files: Vec<&WatchedFile> = snapshot
                        .files
                        .iter()
                        .filter(|(path, file)| {
                            run_state.first_poll
                                || run_state.previous.get(*path) != Some(&file.fingerprint)
                        })
                        .map(|(_, file)| file)
                        .collect();
                    let reverted_paths: Vec<Vec<u8>> = if run_state.first_poll {
                        Vec::new()
                    } else {
                        run_state
                            .previous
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
                        let line_prefix = if multiplexed {
                            Some(format_run_label(run_prefix, &snapshot.workspace, style))
                        } else {
                            None
                        };
                        let text = format_watch_event_human(
                            line_prefix.as_deref(),
                            &changed_files,
                            &reverted_paths,
                            args.stat,
                            args.patch,
                            style,
                            patch_mode,
                        );
                        ctx.print_human(&text)?;
                    }
                    run_state.previous = current_fingerprints;
                }
            }

            run_state.first_poll = false;

            if snapshot.status != RunStatus::Active {
                if ctx.is_json() {
                    let line = format_watch_event_json("ended", &snapshot, &[], &[], false);
                    ctx.print_stdout(&line)?;
                } else if multiplexed {
                    let label = format_run_label(run_prefix, &snapshot.workspace, style);
                    ctx.print_human(&format!("{label}{}.\n", snapshot.status.as_str()))?;
                } else {
                    ctx.print_human(&format!(
                        "agent run {run_prefix} {} {}.\n",
                        style.branch_badge(&escape(snapshot.workspace.as_bytes())),
                        snapshot.status.as_str()
                    ))?;
                }
                run_state.finished = true;
            }
        }

        if tracked.iter().all(|r| r.finished) {
            return Ok(());
        }

        std::thread::sleep(args.interval);
    }
}

fn format_run_label(run_prefix: &str, workspace: &str, style: crate::term::Style) -> String {
    format!(
        "[{} {}] ",
        style.change_id_unique(run_prefix),
        style.branch_badge(&escape(workspace.as_bytes())),
    )
}

fn collect_active_run_ids(repo: &Repo, idx: &OpIndex) -> Result<Vec<String>, CliError> {
    let run_index = RunListIndex::build(idx);
    let mut active_runs = Vec::new();
    for entry in run_index.iter_newest_first() {
        let end = run_index.end_of(entry);
        let is_open = run_index.is_open(entry.start);
        if classify_run_status_with_open(repo, entry.start, end, is_open)? == RunStatus::Active
            && let Some(run) = entry.start.run.as_deref()
        {
            active_runs.push(hex::encode(run));
        }
    }
    Ok(active_runs)
}

fn resolve_initial_watch_runs(
    args: &AgentWatchArgs,
    ctx: &RunContext,
) -> Result<Vec<String>, CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;

    if !args.runs.is_empty() {
        let mut seen = BTreeSet::new();
        let mut resolved = Vec::with_capacity(args.runs.len());
        for prefix in &args.runs {
            let start = resolve_run(&idx, prefix)?;
            let run = start
                .run
                .as_deref()
                .ok_or_else(|| corrupt(start.position))?;
            let id = hex::encode(run);
            if seen.insert(id.clone()) {
                resolved.push(id);
            }
        }
        if resolved.len() > MAX_WATCHED_RUNS {
            return Err(CliError::BadAgentArgs(
                "too many runs requested for watch (maximum 16 simultaneous runs)",
            ));
        }
        return Ok(resolved);
    }

    let active_runs = collect_active_run_ids(&repo, &idx)?;

    if args.all {
        return Ok(active_runs.into_iter().take(MAX_WATCHED_RUNS).collect());
    }

    match active_runs.as_slice() {
        [] => Err(CliError::BadAgentArgs(
            "no active agent run found; pass a run prefix to inspect a finished run",
        )),
        [sole] => Ok(vec![sole.clone()]),
        _ => Err(CliError::BadAgentArgs(
            "multiple active agent runs found; pass explicit run prefixes or --all",
        )),
    }
}

fn poll_cycle(
    tracked: &mut Vec<TrackedRun>,
    discover_new: bool,
    compute_diffs: bool,
    include_patch: bool,
    ctx: &RunContext,
) -> Result<Vec<Option<PollSnapshot>>, CliError> {
    // Open under LockMode::Read for this poll cycle only; dropped on return.
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;

    if discover_new && tracked.len() < MAX_WATCHED_RUNS {
        let active_ids = collect_active_run_ids(&repo, &idx)?;
        let known: BTreeSet<String> = tracked.iter().map(|r| r.run_id.clone()).collect();
        for id in active_ids {
            if tracked.len() >= MAX_WATCHED_RUNS {
                break;
            }
            if !known.contains(&id) {
                tracked.push(TrackedRun::new(id));
            }
        }
    }

    let mut snapshots = Vec::with_capacity(tracked.len());
    for run_state in tracked.iter() {
        if run_state.finished {
            snapshots.push(None);
            continue;
        }
        let snap = poll_run_in_cycle(&repo, &idx, &run_state.run_id, compute_diffs, include_patch)?;
        snapshots.push(Some(snap));
    }
    Ok(snapshots)
}

fn same_primary_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

enum TargetWorkspace<'a> {
    Current(&'a Repo),
    Opened(Box<Repo>),
    Unavailable(String),
}

fn open_target_workspace<'a>(primary_repo: &'a Repo, workspace_name: &str) -> TargetWorkspace<'a> {
    if workspace_name == primary_repo.workspace_name() {
        return TargetWorkspace::Current(primary_repo);
    }
    let root = match workspace_registry::read_workspace_root(primary_repo.dir(), workspace_name) {
        Ok(Some(root)) => root,
        Ok(None) => {
            return TargetWorkspace::Unavailable(format!(
                "workspace '{workspace_name}' root is not registered"
            ));
        }
        Err(err) => {
            return TargetWorkspace::Unavailable(format!(
                "workspace '{workspace_name}' registry error: {err}"
            ));
        }
    };
    if !root.is_dir() {
        return TargetWorkspace::Unavailable(format!(
            "workspace root '{}' does not exist or is not a directory",
            root.display()
        ));
    }
    match Repo::open_with_options(
        &root,
        LockMode::Read,
        Some(SECONDARY_LOCK_TIMEOUT),
        Some("agent watch"),
    ) {
        Ok(ws_repo) => {
            if !same_primary_dir(ws_repo.dir(), primary_repo.dir()) {
                return TargetWorkspace::Unavailable(format!(
                    "workspace root '{}' points to a different repository",
                    root.display()
                ));
            }
            TargetWorkspace::Opened(Box::new(ws_repo))
        }
        Err(err) => TargetWorkspace::Unavailable(format!(
            "cannot open workspace '{}' at '{}': {err}",
            workspace_name,
            root.display()
        )),
    }
}

fn poll_run_in_cycle(
    repo: &Repo,
    idx: &OpIndex,
    target_run_id: &str,
    compute_diffs: bool,
    include_patch: bool,
) -> Result<PollSnapshot, CliError> {
    let start = resolve_run(idx, target_run_id)?;
    let end = run_end(idx, start);
    let is_open = idx.run_is_open(&start.op_id);
    let status = classify_run_status_with_open(repo, start, end, is_open)?;
    let run_bytes = start
        .run
        .as_deref()
        .ok_or_else(|| corrupt(start.position))?;
    let meta = read_run_metadata(repo, run_bytes);
    let workspace_name = meta
        .workspace_name
        .unwrap_or_else(|| Repo::DEFAULT_WORKSPACE_NAME.to_owned());

    let start_record = decode_record(idx, start.position)?;
    let delegation_record: Option<DelegationRecord> = start_record
        .delegation
        .as_deref()
        .and_then(|named| crate::commands::log::read_delegation_record(repo, run_bytes, named));
    let (allow_patterns, deny_patterns) = delegation_record
        .as_ref()
        .map(|rec| delegation_scope_patterns(rec, &repo.config().repository))
        .unwrap_or_default();

    let target_ws = open_target_workspace(repo, &workspace_name);
    let target_repo = match &target_ws {
        TargetWorkspace::Current(r) => *r,
        TargetWorkspace::Opened(r) => r.as_ref(),
        TargetWorkspace::Unavailable(reason) => {
            return Ok(PollSnapshot {
                run_id: hex::encode(run_bytes),
                workspace: workspace_name,
                status,
                available: false,
                unavailable_reason: Some(reason.clone()),
                allow_patterns,
                deny_patterns,
                files: BTreeMap::new(),
            });
        }
    };

    let overlay = ScanOverlayStore::new(target_repo.store(), target_repo.config().hash);
    let scan = match wc::scan::scan_revision_with_store_for_status(target_repo, idx, &overlay) {
        Ok(scan) => scan,
        Err(err) => {
            return Ok(PollSnapshot {
                run_id: hex::encode(run_bytes),
                workspace: workspace_name,
                status,
                available: false,
                unavailable_reason: Some(format!("failed to scan workspace: {err}")),
                allow_patterns,
                deny_patterns,
                files: BTreeMap::new(),
            });
        }
    };

    let before_view_id = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_view = View::decode(&overlay.get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc_id = before_view
        .workspace(workspace_name.as_bytes())
        .unwrap_or_else(|| before_view.default_working_copy());
    let before_tree = Change::decode(&overlay.get(before_wc_id)?)
        .map_err(KernelError::from)?
        .tree;

    let live_tree = if let Some((ref new_view, _)) = scan.changed {
        let wc_id = target_repo.workspace_working_copy(new_view)?;
        Change::decode(&overlay.get(wc_id)?)
            .map_err(KernelError::from)?
            .tree
    } else if let Some(current_view_id) = idx.current_view() {
        let current_view =
            View::decode(&overlay.get(current_view_id)?).map_err(KernelError::from)?;
        let wc_id = target_repo.workspace_working_copy(&current_view)?;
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
        workspace: workspace_name,
        status,
        available: true,
        unavailable_reason: None,
        allow_patterns,
        deny_patterns,
        files,
    })
}

fn format_watch_event_human(
    line_prefix: Option<&str>,
    changed: &[&WatchedFile],
    reverted: &[Vec<u8>],
    stat: bool,
    patch: bool,
    style: crate::term::Style,
    patch_mode: PatchRenderMode,
) -> String {
    let mut out = String::new();
    let mut stat_diffs = Vec::new();
    let prefix_str = line_prefix.unwrap_or("");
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
            let _ = writeln!(out, "{prefix_str}{trimmed}{scope_badge}");
        } else {
            let _ = writeln!(out, "{prefix_str}{code} {path_str}{scope_badge}");
        }
        if patch && let Some(ref d) = file.diff {
            stat_diffs.push(d.clone());
        }
    }
    for path in reverted {
        let _ = writeln!(
            out,
            "{prefix_str}{} {}",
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
        let ws_esc = escape_cow(snapshot.workspace.as_bytes());
        obj.field_str("workspace", &ws_esc);
        obj.field_str("status", snapshot.status.as_str());
        obj.field_bool("available", snapshot.available);
        obj.field_str(
            "availability",
            if snapshot.available {
                "available"
            } else {
                "unavailable"
            },
        );
        if let Some(ref reason) = snapshot.unavailable_reason {
            let reason_esc = escape_cow(reason.as_bytes());
            obj.field_str("unavailable_reason", &reason_esc);
        }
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
